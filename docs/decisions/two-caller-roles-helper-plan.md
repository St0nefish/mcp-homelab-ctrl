# Two caller roles: helper and protocol implementation plan

> Image pinning described below was removed per the owner's image policy (AGENTS.md, Image Tags).

This is the point-in-time plan for the helper side of
[`two-caller-roles.md`](two-caller-roles.md), implemented; where a statement here and the
code differ, the code is the truth, and the places that differ are corrected in the text
(R3, R11, the floor table, the seed and the lifecycle in section 4, the report in section
6). The server side (approval engine, gates, grant schema, secrets) has a separate plan.
Callers: the **admin** (operator sessions, the CLI, and trusted automation whose gate is
`none`; role `admin`, only the floor applies) and the **tenant** (grant tokens; role
`tenant`, judged against its allowance and the baseline). Paths are relative to
`crates/hlctrl-priv/src/` unless stated otherwise.

## Resolutions of the plan review (2026-11-07)

- **R1, one protocol bump.** All breaking wire changes go into a single bump to `PROTOCOL` 5,
  because no release ships between commits. C4's `PolicyGetResult` trim does not bump again.
- **R2, elevated services are pinned by definition, not only by image repository.** A
  baseline elevated item survives a tenant run only while the service's canonical
  definition, minus the image tag and digest, is unchanged. Elevated is everything
  root-equivalent or host-reaching, and no more (`fn elevated(&Item, service_items,
  &HostRoots)`, judged against every root of the node's policy, which holds
  `fs.allow_paths`): `privileged`; a `cap_add` of `ALL`, `SYS_ADMIN`, `SYS_MODULE`,
  `SYS_RAWIO`, `SYS_PTRACE`, `SYS_BOOT`, `SYS_TIME`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`,
  `BPF`, `PERFMON`, `MAC_ADMIN`, `MAC_OVERRIDE`, `SYSLOG`, `MKNOD`, `LINUX_IMMUTABLE` or
  `SYS_RESOURCE`, and of `NET_ADMIN` or `NET_RAW` only with the host's (or another
  container's) network; every host namespace (`pid`, `ipc`, `uts`, `userns`, `cgroup`,
  network `host`); unconfined `security_opt`; `devices` and `device_cgroup_rules`; any
  docker socket bind in any mode; any bind whose source is one of `/`, `/etc`, `/root`,
  `/boot`, `/usr`, `/var/lib/docker`, `/run`, `/proc`, `/sys`, `/dev` in any mode, or is
  outside the policy roots, but for a read-only bind of the benign host paths (time zone,
  CA trust store, `/etc/hostname`, `/etc/machine-id`; `BENIGN_READ_ONLY`); a writable
  `docker/system` bind; a write-tier socket proxy (`Item::SocketProxy` of tier `write`);
  block or overlay volumes; `use_api_socket`, `build.privileged`, shared propagation and
  writable recursive binds. Other capabilities are out-of-scope items but not elevated.
  The server's `shared` check reads the same definition (`elevated_allowance`).
  - A service that builds its image never qualifies.
  - Before a tenant run that starts containers, the helper pulls the image of each such
    service it starts and pins the run to the digest the registry served (the allowance
    pin's path: `pull_pins`, the per-run override, the same `pull_budget_secs`; a failed
    pull refuses the run, reason `image_pull_failed`), then inspects it: the render must
    show the pin, its `RepoDigests` must be non-empty (it came from a registry) and no
    `build:` of the project may produce it. Otherwise the elevated items do not apply and
    the run is refused `capability:image_unverified`. A report pulls nothing and judges
    the image as the run will pin it.
  - The seed admits no elevated item (owner decision D12): one reaches the baseline only
    through an admin run or `compose.baseline_add`.
  - `compose.baseline_add` re-pins a service only when every elevated item it then holds
    is approved in the call or already valid under the current digest.
  - A grant allowance that names the elevated item itself (for example
    `privileged: true` for that service) lifts the pin. The owner then granted it
    knowingly.
  - The pin is a tenant protection only: an admin's dry run and run judge baseline
    membership without it, and an admin run records the new digest.
  - Reason: with only the repository pinned, a tenant could change `command`,
    `entrypoint`, `user` or `environment` and turn the admin's privileged service into
    host root.
- **R3, `secrets_interpolation` is a scrub for the project's own `secrets/`** (record Q11).
  An `include` `env_file` or `--env-file` directly in the project's own `secrets/` is rule
  `secrets_source`, allowed for both roles because the exact-match scrub covers the values it
  supplies. Interpolating from another directory's `secrets/`, or from a subdirectory of the
  project's own (which the scrub reads only best-effort), stays refused for every caller
  (`secrets_interpolation`).
- **R4, add `compose.baseline_add`** (admin only, EX lock, union). The server calls it after
  an approved change, so the next `up` doesn't ask again.
- **R5, the `zfs.*` and `btrfs.*` params carry `role` too**, for the ADMIN rows H5.5–H5.9.
- **R6, admin absolute paths.** A new absolute path form (C8) for admin reads outside the
  roots (`/etc`) and D7 writes outside the roots. It is checked against the read and write
  floor on the resolved path. Tenants can't use it.
- **R7, seeding sees only what containers show.** It cannot observe project-level objects or
  unknown keys. This is accepted and documented: an admin `up` records them.
- **R8, `compose.config` renders every profile** for the item report.
- **R9, server-side grant check.** A grant `binds` entry at or above a projects root is
  refused at grant creation unless `secret_mounts` is set.
- **R10, names:** `shared` (not `grant_defaults`); `secret_mounts` is a bool in the allowance
  fields.
  - `group_add` stays a tenant out-of-scope item, `Item::GroupAdd{group}`, not deleted. It can
    reach the docker or disk groups.
- **R11, the admin record is written after the judge and before the verb.** A failed verb
  still leaves the admin's intent recorded. It records only what the run deploys: an admin
  `up` of named services replaces the entries of those services and what they depend on
  (`ops/compose.rs` `deployed_services`, `baseline::admin_record`'s `deployed`) and keeps
  every other entry; a whole-project run covers every service. `start` and `restart`
  record nothing, and a one-shot records nothing of its own: the server adds exactly the
  items the owner approved for it (`compose.baseline_add`).
- **R12, `compose.ps` takes `PsParams{project, role}`.**
- **R13, the `floor:*` bind rule ids keep their names** for wire stability. `hints` and the docs
  describe them by role.

## 1. Role on the wire

**Placement:** `role` goes on each params type, not on the envelope.

- `proto/wire.rs` `decode_client_message` refuses any member outside the envelope.
- Digests (`proto/digest.rs`) cover params and result only, so an envelope field would skip
  the `PrivClient` skew refusal (`proto/version.rs` `skew` / `op_mismatch`).
- A required `role` member makes a missing role a `schema` error with field `role`
  (`proto/ops.rs` `parse_params`), which fails closed.
- `#[serde(flatten)]` can't be combined with `deny_unknown_fields`, so the field is added
  explicitly to each struct.

**Ops that get `role: Role`:**

- **`proto/docker_ops.rs`:** `RunParams`, `BuildParams`, `OneshotParams`, `ConfigParams`,
  `ExecParams`, `LogsParams`, and a new `PsParams {project, role}`. `ProjectParams` stays for
  `compose.locate`.
- **`proto/fs_ops.rs`:** `PathResolveParams`, `PathStatParams`, `DirListParams`,
  `DirCreateParams`, `DirRemoveParams`, `FileReadParams`, `FileWriteParams`,
  `FileAttrsParams`, `FileRemoveParams`, `FileRenameParams`, `SecretSetParams`,
  `SecretEnvKeysParams`, `SecretEnvSetParams`, `SecretGenerateParams`, `SecretCopyParams`.
- **The `zfs.*` and `btrfs.*` mutation params (R5).**
- `ContainerParams` (`docker.container_inspect` / `container_detail`) also gets it, for
  tenant confinement.

**New wire types** (`proto/role.rs`, re-exported from `proto/mod.rs`). They are externally
tagged, `"admin" | {"tenant": {...}}`, like `ComposeVerb::Kill`:

```rust
#[serde(rename_all = "snake_case")]
pub enum Role { Admin, Tenant(TenantRole) }

#[serde(deny_unknown_fields)]
pub struct TenantRole {
    pub projects: ProjectSet,                 // BTreeSet<ProjectName>, 1..=256, try_from-validated
    #[serde(default)] pub allowance: Allowance,
}
```

**Inside the helper:**

- The wire role becomes `ops/caller.rs` `Caller` (`Admin | Tenant(TenantRole)`), converted
  once per handler.
- `Caller::Tenant` offers `require_project(&ProjectName)` and `allowance_for(service)`.
- Nothing else can build a `TenantRole`.

**Fail-safe mapping in C1:** a grant principal maps to a Tenant whose project set is the
call's project and whose allowance is empty, never to Admin. The server plan replaces this
with real resolution.

## 2. Compiled-in role behaviour

The new `compose/judge.rs` separates judging from deciding:

```rust
pub enum Class { Keep(Rule), Strict(Rule), OutOfScope { item: Item, rule: Rule, elevated: bool }, InScope(String) }
pub struct Judged { service: Option<String>, kind: HostPathKind, path: String, read_only: bool, class: Class }
pub struct Findings { keep: Vec<Judged>, rest: Vec<Judged> }   // the constructor splits; fields private
impl Findings { pub fn decide(self, c: &Caller, baseline: &Baseline) -> Decision }  // keep refused first, then match c
```

- **`Decision`** is `{ refusals: Vec<BindViolation>, items: Vec<RenderItem>, reports: Vec<HostPathReport> }`.
- **Admin:** `admin::decide(&[Judged])` admits `Strict`, `OutOfScope` and `InScope`.
- **Tenant:** `tenant::decide(&TenantRole, &Baseline, &[Judged])` refuses `Strict`. It refuses
  `OutOfScope` unless the item is in the baseline (subject to R2) or in the allowance.
- **Exhaustive classing:** an exhaustive match `judge::class_of(FixedBindRule)` (no
  wildcard) means a new rule can't be added without picking its class.

### Per-rule mapping (helper audit rows)

**`compose/bind.rs` `judge`** splits into phase A (things that can't be judged) and phase B
(scope), and returns a `Class`. It no longer takes `&Bind`.

- **Phase A:**
  - Keep: `invalid_path`, `io`, and `secrets_interpolation` (R3).
  - Strict: `remote_include` (H1.14), `interpolated` (H1.15), `symlink` (H1.2),
    `not_regular_file` (H1.16).
- **Item construction:** `Item::Bind{source: real, rw}` (or `ContainerRef`, `BuildContext`,
  `ForeignSecret`). When a tenant's allowance or baseline admits the item, phase B, including
  the secret scan, is skipped.
- **Phase B, `OutOfScope`:**
  - `container_ref` (H1.1)
  - `floor:docker_system` (H1.4; rw is elevated)
  - `floor:run_secrets` (H1.5)
  - `floor:project_dir` (H1.6)
  - `floor:project_file` (H1.7; rw only, ro is `InScope`)
  - `floor:secret_dir` (H1.8)
  - `floor:other_project` (H1.9)
  - `floor:foreign_secret` (H1.10)
  - `floor:scan_limit` (H1.11)
  - `outside_project` (H1.13, a project item)
  - `writable_contains_*` (H1.17, H1.18)
  - `not_allowed` (H1.19)
- **Removed rules:**
  - `floor:snapshot_dir` as its own bind rule (H1.3); such paths are judged as ordinary paths.
  - `read_only_required:*` (H1.20). Remove `BindRule::ReadOnlyRequired`, which forces a
    `hints` change in hlctrl-core.
- **Rule 7 "allow"** now reads the tenant allowance (`binds`, `bind_classes` via
  `policy/classes.rs` `BindClass`, which gains `DockerState`, and `devices`) in
  `tenant::decide`.
- **Socket proxies:**
  - A vetted read-tier proxy is `InScope`.
  - A write-tier proxy (H1.21) is `OutOfScope`, as `Item::SocketProxy{repo, tier}`.
  - `socket_proxy_unverified` (H1.22) is Strict.

**`compose/content.rs`** (`items`, `check`, `volumes`, `networks`) emits `Judged` items
without `CapGrant`, and the node-policy `image_gate` goes.

- **Capabilities and modes:**
  - H2.1 privileged and H2.2 `cap_add` are `OutOfScope`. The root-equivalent capabilities
    of R2 are elevated, `NET_ADMIN` and `NET_RAW` only with the host's network.
  - H2.3 host network is `OutOfScope`. A broken or looping `service:` chain stays Keep.
  - H2.4 `pid: host` is elevated. A `service:` reference within the project is `InScope`.
  - H2.5 `security_opt` is elevated.
  - H2.6–H2.8 and H2.10–H2.12 are `OutOfScope`.
  - H2.9 `group_add` is `OutOfScope` as `Item::GroupAdd` (R10).
- **Image pins (H2.13/H2.14):** they apply only when a tenant allowance has an `image` pin.
  `pin_candidates` (`compose/mod.rs`) takes that allowance's `image` plus the vetted proxies,
  for tenants only. Admin gets no pins and no pulls.
- **Volumes and networks (H1.26–H1.30):**
  - `Item::Volume{name, rw}` and `Item::Network{name}`.
  - A volume definition with a driver (H1.25) is the project item `VolumeDef{name, driver,
    type}`. Block-device and overlay volumes are elevated.
- **Keys the judge doesn't know (H2.15–H2.20):** `compose/extract.rs` `Refused` becomes
  `OutOfScope`, as `Item::UnknownKey{path, value}`.
  - Elevated: `use_api_socket`, `build.privileged`, propagation `shared`/`rshared`,
    `recursive: writable`.

**`compose/mod.rs`:** `precheck` and `full_check` take `&Caller` and return `Findings`. They
no longer take a `rt.policy.bind()` or `compose()` argument.

**`ops/compose.rs`:**

- `prepare` takes `&Caller` and a `&mut BaselineTxn`. It records (admin) or intersects (tenant)
  the baseline, then refuses via `Decision.refusals`.
- `refuse_stale` (H1.31) runs for tenants only.
- `refuse_privileged_service` (H3.2) runs for a tenant without `allowance.exec_privileged`;
  admin skips it. The `rt.policy.exec_into_privileged()` read goes.
- `ps` takes `PsParams`.

**`ops/docker.rs` `exec` / `logs`:**

- H3.1: the privileged check runs only for a tenant without `exec_privileged`.
- H3.4: for a tenant, the resolved container's `com.docker.compose.project` label must be in
  `projects`. Otherwise the call is `denied` with rule `tenant_scope`.

**`ops/secret.rs`:** H4.16, a tenant needs the target project, and both ends for
`secret.copy`, in `projects` (`tenant_scope`).

**`ops/mod.rs` `check` / `check_abs`, `floor.rs`, `guard.rs`:**

- `check` takes `&Caller`.

- New `floor.rs` `fn refuses(rule, op: Operation, caller: CallerKind) -> bool`, a single
  const match table:

  | Rule | Refused for everyone | Refused for tenants only |
  |---|---|---|
  | `snapshot_dir` (H4.5) | writes | reads |
  | `docker_system` (H4.6, H5.3) | mutations | reads |
  | `helper_integrity` (the helper's own files) | writes | reads |
  | `pseudo_fs` (`/proc`, `/sys`, `/dev`) | everything | |
  | `run_secrets`, `secret_dir`, `secret_name`, `secret_content` (H4.7–H4.9) | everything | |

  `secret_name` keeps `.htpasswd`, `acme.json` and the key-file extensions that a sniff
  cannot judge; `secret_content` is judged on the bytes (a PEM or RFC 4716 private-key
  block, or a PuTTY key).

- For admin reads, `guard.rs` `RuleSet` gains `evaluate_read_admin`. It skips the `allow_paths`
  closed fallthrough (H4.1) but still applies `block_paths` (H4.3) and the `run_secrets` hard
  block.

- `root_itself` (H4.4) is refused for tenants only.

- H4.10–H4.13 (symlink, setuid, setid, hardlink) stay floor.

**Risks:**

- Splitting phase A from phase B changes the order of `bind.rs` `judge`. A Strict refusal must
  not be hidden behind an earlier `OutOfScope`.
- `bind/tests.rs` has to be rewritten per role.
- The C3 adapter keeps the old tests green while the structure changes.

## 3. The allowance type (`proto/role.rs`)

```rust
#[serde(deny_unknown_fields)] pub struct Allowance {
  #[serde(default)] pub all: AllowanceFields,
  #[serde(default)] pub services: BTreeMap<ServiceName, AllowanceFields>,   // effective = all ∪ services[svc]
  #[serde(default)] pub exec_privileged: bool,
}
#[serde(deny_unknown_fields)] pub struct AllowanceFields {
  networks: Vec<NetworkName>, volumes: Vec<VolumeGrant{name: VolumeName, mode: Mode}>,
  binds: Vec<BindGrant{source: AbsPath, mode: Mode}>, bind_classes: Vec<BindClassName /*gpu|host_metrics|host_logs|docker_state*/>,
  devices: Vec<DeviceName /* /dev/... or CDI */>, gpu: bool, cap_add: Vec<CapName /* bare, not ALL */>,
  group_add: Vec<GroupName>, privileged: bool, host_network: bool, host_namespaces: Vec<NamespaceKind /*pid|ipc|uts|cgroup|userns*/>,
  security_opt: Vec<SecurityOpt>, device_cgroup_rules: Vec<CgroupRule>, log_drivers: Vec<LogDriverName>,
  socket_proxy: ProxyTier /*none|read|write*/, volume_drivers: Vec<VolumeDriverKind /*nfs|cifs*/>,
  network_drivers: Vec<NetworkDriverKind /*macvlan|ipvlan*/>, annotations: bool, oom: bool,
  secret_mounts: bool, image: Option<ImageRef>,
}
```

- **Serde:** every field is `default`, and skipped on serialize when it is empty.
- **Validation:** lists hold at most 256 entries. The newtypes are try_from-validated: no `*`,
  `?` or `[`, plus NUL and length checks. `AbsPath` is an absolute `NormPath`. `Mode` is
  `ro|rw`, and rw subsumes ro.
- **Who does what:** the controller resolves the allowance (grant rule ∪ `shared`, narrowed by
  services). The helper only validates and matches it.
- **`image`:** the server refuses a grant spec in which two allow rules that can apply to one
  service of one project name different `image`s (`allowance_image_conflict`, `index` the
  later rule, the message names the earlier; any two container rules on one node count; spec
  create, replace and patch only). A stored grant with such a pair still loads and fails
  closed at run time: the earlier rule's allowance and pin hold, and the later rule adds
  nothing to that entry (`image_gate` pins allowance-admitted items to the image).
- **`secret_mounts`** gives the old `contains_secrets` exemptions (the rule 3 ancestor half,
  the rule 4 scan, rule 8) to a bind that the same allowance admits.
- **Capability matching** reuses `policy/caps.rs`.

## 4. The baseline store (new `baseline/` module: `mod.rs`, `item.rs`, `store.rs`, `seed.rs`)

**Items** (`baseline/item.rs`; serde, tagged `"kind"`):

- **Per service:**
  - `Bind{source, rw}`, `ContainerRef{name}`, `BuildContext{path}`, `ForeignSecret{path}`
  - `Volume{name, rw}`, `Network{name}`
  - `Privileged`, `Cap{name}`, `GroupAdd{group}`, `HostNetwork{mode}`, `Namespace{kind, target}`
  - `SecurityOpt{opt}`, `DeviceCgroupRule{rule}`, `Gpu{runtime?}`, `Device{name}`
  - `Annotation{key}`, `LogDriver{driver, options}`, `Oom{key, value}`
  - `SocketProxy{repo, tier}`
  - `UnknownKey{path, value}`, where the value is canonical JSON from the same canonicaliser
    as `proto/digest.rs` `write_canonical`.
- **Per project:** `Include{path}`, `NetworkDef{name, driver, opts}`, `VolumeDef{name, driver,
  type}`, `TopLevel{path, value}`.
- **Elevated:** `fn elevated(&Item, service_items, &HostRoots) -> bool` is the single compiled-in definition (R2).

**File:** `/var/lib/hlctrl-priv/baseline/<project>.json` (const `BASELINE_DIR`). `Runtime`
gains `baseline: BaselineStore`, so tests can relocate it.

```json
{"version":1,"project":"app","origin":"admin_run|seed|tenant_narrow","updated":"<rfc3339>",
 "project_items":[...],"services":{"web":{"definition_digest":"<sha256>"|null,"built":false,"items":[...]}}}
```

- `definition_digest` (R2) is the canonical digest of the service definition minus the image
  tag and digest. It is recorded when the service has an elevated item.
- An unknown `version` is refused for a tenant (`baseline_unreadable`) and overwritten by an
  admin.
- The size cap is 1 MiB.

**Store** (`baseline/store.rs`):

- **Directory:** opened with `openat2` and `RESOLVE_NO_SYMLINKS`. It must be root-owned and
  not group- or world-writable, checked like `ops/sanoid.rs`. It is created at 0700 if
  missing.
- **Writes:** `O_CREAT|O_EXCL|O_NOFOLLOW` at 0600, write, fsync, `renameat`, fsync the
  directory.
- **Locking:** `write(&self, _lock: &ExclusiveProjectLock, ..)`. The lock token can only be
  minted by `Locker::scope` with `KeySet::project(dir_name, Ex)`. Reads take SH.
- **Provisioning:** `packaging/systemd/hlctrl-priv.tmpfiles.conf` gains
  `d /var/lib/hlctrl-priv 0700 root root -` and
  `d /var/lib/hlctrl-priv/baseline 0700 root root -`. Ansible and `flake.nix` both read it.

**Lifecycle** (`ops/compose.rs` `prepare`):

- **Admin:** after the judge, replace the record's entries for the services the run deploys
  (all of them for a whole-project run) and the project items with the render's, then run the
  verb (R11). `start`, `restart` and a one-shot record nothing.
- **Tenant, with a record:**
  - New baseline = old baseline ∩ the render's items, per service and per project.
  - An elevated item survives only if `definition_digest` is unchanged and the service doesn't
    build, unless the allowance names the item (R2).
  - Write back if the set got smaller, then decide.
- **Tenant, no record:** seed, intersect, write, decide.
- `compose.config` never writes; it seeds in memory only.
- Renaming a service drops its items.

**Seed** (`baseline/seed.rs`):

- **Source:** `docker inspect` of the project's containers (label
  `com.docker.compose.project=<p>`), grouped by `com.docker.compose.service`. It reuses and
  extends `docker/parse.rs` `container_inspect_with`.
- **What it reads:**
  - mounts (bind source canonicalised by `HostFs`, RW), volumes, networks;
  - CapAdd, Privileged, NetworkMode, PidMode, IpcMode, UTSMode, CgroupnsMode, UsernsMode;
  - SecurityOpt minus docker's defaults, Devices, DeviceCgroupRules, LogConfig, GroupAdd.
- **Elevated items:** none is seeded (owner decision D12): a container does not show the
  definition it was started from, so an elevated item reaches the baseline only through an
  admin run or `compose.baseline_add`.
- **Not seeded (R7):** project items and unknown keys.

**Read op `compose.baseline`:**

- `Method::ComposeBaseline`, `BaselineParams{project, role}`.
- Returns `BaselineView{ exists, origin, updated, project_items, services }`, with a seed
  preview when no record exists.
- Tenants are confined to their `projects`.

**Write op `compose.baseline_add` (R4):**

- Takes `{project, role: admin, items}`.
- Admin only. It takes the EX lock and unions the items into the record.

## 5. Retiring node-policy keys

- **No compatibility window.** The retired keys (`exec_into_privileged`, `bind`,
  `compose.grants`, `compose.networks`) are not in the schema: `deny_unknown_fields` refuses
  them like any unknown key. The owner removes them from every node policy before the
  release (`two-caller-roles-upgrade.md`).
- **Guidance:** `policy::schema::RETIRED_KEYS` names, per key, where its content goes (grant
  compose allowance, `exec_privileged`, or the `server.yaml` `shared` section). When the
  typed parse fails and the file sets one, the loader returns `LoadError::RetiredKey` with
  that text instead of serde's message.
- **Delete:** `BindSection`, `BindProfile`, `CapGrant`, `GrantKey`, `Bind`,
  `Compose::grant/networks`, `Profile`, and the profile/grant `PolicyError` variants.
- **No warnings:** nothing loads with a warning; `policy.sync`'s result is `{digest}`.
- **`PolicyGetResult`** drops `exec_into_privileged`, `bind` and `compose.grants/networks`.

## 6. Approval hook: `compose.config` as the judge-only dry run

- **Params:** `ConfigParams { project, candidate?, role, report_shared? }`. It renders with
  every profile enabled (R8). `report_shared` is the server's `shared` allowance fields, for
  the report only: an item they would admit is reported `in_shared`, and they admit nothing.
- **`ConfigReport` gains:**
  - `items: Vec<RenderItem{ service?, item, elevated, rule, status: in_baseline|in_allowance|in_shared|new }>`
    (an elevated baseline item is `in_baseline` only while its definition pin holds), and the
    services' `depends_on` edges, which the server reads to ask only about what a named `up`
    deploys;
  - `refusals: Vec<BindViolation>`, what a run by this role would refuse;
  - `baseline: recorded|seeded|none`.
- **`BindViolation`** gains an optional `item`, so a tenant refusal can name the grant field
  that would admit it.
- **Server use:** the server diffs `status == new` against `shared` and its triggers (server
  plan). For exec approval it reads `privileged` from `docker.container_inspect`.

## 7. Tests

**Unit:**

- **`compose/judge.rs`:** an exhaustive table that maps every rule to its class.
- **`bind/tests.rs`, `content/tests.rs`:** an admin × tenant matrix:
  - admin admits `OutOfScope` and `Strict` and refuses Keep;
  - a tenant is refused when nothing admits an item, and admitted when its allowance or the
    baseline does;
  - a tenant is refused on Strict whatever it holds;
  - rw/ro subsumption.
- **`baseline/*`:**
  - the intersection only ever narrows;
  - the definition pin (R2), and that a built service never qualifies;
  - renaming a service drops its items;
  - the store refuses a symlinked or group-writable directory, replaces atomically, and
    rejects a version mismatch;
  - the seed is built from the inspect fixtures.
- **`proto/role.rs`:** unknown fields, wildcards and `ALL` are refused. A missing `role` is a
  `schema` error with field `role`, for every op.
- **`policy/*`:** a retired key fails the load with `LoadError::RetiredKey`, naming where its
  content goes; a still-unknown key fails it with a parse error.
- **`ops/docker/tests.rs`:** `tenant_scope` and `exec_privileged`.
- **`tests/fs_ops.rs`:**
  - admin reads of `.zfs` and `docker/system` are admitted and writes are refused;
  - tenant behaviour is unchanged;
  - `root_itself` per role.
- **Snapshot:** `UPDATE_PROTO_SCHEMA=1 cargo test -p hlctrl-priv proto_schema_snapshot`.

**VM:**

- **`integration/helper/policy.yaml`:** drop `exec_into_privileged`, `bind:` and
  `compose.grants/networks`.
- **`crates/hlctrl-core/tests/integration/helper_adversarial.rs`:**
  - The exec, binds, oneshot, bind-classes/socket-proxy and capabilities tests become tenant
    cases with allowances, plus admin positive cases.
  - Drop the `read_only_required` expectations.
- **`helper_happy.rs`:** pass `Role::Admin`.
- **New `helper_baseline_ratchet`:**
  - an admin `up` records the baseline, and a tenant `up` then passes;
  - a tenant that drops a bind shrinks the baseline, and re-adding it is refused;
  - seeding from containers started over ssh;
  - the definition pin, so changing `command` on a privileged service is refused for a
    tenant.
- **Builders:** `helper_util.rs` and `hlctrl-test-harness/src/helper.rs` gain `admin()` and
  `tenant(..)`.
- **`crates/hlctrl-compose/tests/integration/scheduler.rs`** runs as admin.

## 8. Commit sequence

C2 and C7 depend only on C1. C8 depends on C7. C3 → C4 → C5 → C6 run in order.

1. **C1 `feat(priv)!: carry the caller role on helper requests`.**
   - Adds `proto/role.rs` and the `role` fields: the `zfs`/`btrfs` params (R5),
     `ContainerParams` and `PsParams`.
   - Adds `ops/caller.rs`, bumps `PROTOCOL` to 5 (R1), and updates the snapshot.
   - The handlers decode the role and ignore it.
   - Every controller constructor changes (hlctrl-core `node_ops`, `logs`, `files/*`,
     `priv_client/testing.rs`; hlctrl-compose `dispatch.rs`; hlctrl-cli; the test harness).
   - hlctrl-mcp maps the principal with the fail-safe mapping.
   - The VM tests pass `Role::Admin`.
   - Docs: `node-privileged-helper.md` §4.
2. **C2 `feat(priv): tenant project confinement and role-decided privileged exec`.**
3. **C3 `refactor(priv): separate the compose judge from the role decision`**, with a temporary
   `LegacyDecider`.
4. **C4 `feat(priv)!: compiled-in admin and tenant compose rules; retire the node-policy allowlists`.**
   - Also covers `hints`, `node_policy.rs`, and removing `hlctrl-cli` `policy_audit`.
   - Updates the docs, `packaging/policy.example.yaml`, the VM policy and the tests.
5. **C5 `feat(priv): per-project baseline ratchet`.** Covers the store, seeding, the
   lifecycle, `compose.baseline` and the tmpfiles entry.
6. **C6 `feat(priv): compose.config reports render items; compose.baseline_add`.**
7. **C7 `feat(priv): admin reads past the read floor`.**
8. **C8 `feat(priv): admin absolute paths outside the roots`** (R6).

Each commit carries its own docs and tests, and builds with fmt, clippy and the workspace
tests passing.

## 9. Changes needed in the controller crates (server plan)

- **hlctrl-core:**
  - a `CallerRole` threaded from both edges (the CLI is Admin; MCP takes it from the
    principal);
  - `files/validate.rs` reads `refusals` and `items`;
  - `node_policy.rs`;
  - `hints`, made role-aware.
- **hlctrl-compose:** `dispatch.rs` and the scheduler carry the role.
- **hlctrl-mcp:**
  - maps principal → `Role`, and grant → `TenantRole` with the resolved allowance;
  - the CLI and MCP surfaces for `compose.baseline`.
